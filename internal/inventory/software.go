package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

func (s *Scanner) scanSoftware(ctx context.Context, lang, homeDir, rootDir string, frag *model.ScanFragment) {
	s.scanMacOSApps(ctx, lang, homeDir, rootDir, frag)
	s.scanHomebrew(ctx, lang, rootDir, frag)
	s.scanNPMAndNPX(ctx, lang, homeDir, rootDir, frag)
	s.scanPythonAndLocalBin(ctx, lang, homeDir, frag)
}

func (s *Scanner) scanMacOSApps(ctx context.Context, lang, homeDir, rootDir string, frag *model.ScanFragment) {
	appRoots := []string{
		joinRoot(rootDir, "Applications"),
	}
	if homeDir != "" {
		appRoots = append(appRoots, filepath.Join(homeDir, "Applications"))
	}

	seen := make(map[string]struct{})
	for _, appsDir := range appRoots {
		if ctx.Err() != nil {
			return
		}
		entries, err := os.ReadDir(appsDir)
		if err != nil {
			s.addWarningIfError(frag, lang, appsDir, err)
			continue
		}
		for _, entry := range entries {
			if ctx.Err() != nil {
				return
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			fullPath := filepath.Join(appsDir, name)
			if strings.HasSuffix(name, ".app") && isDirOrSymlinkToDir(fullPath, entry) {
				s.inspectMacOSApp(ctx, lang, fullPath, seen, frag)
				continue
			}
			// Check 1-level subdirectories such as /Applications/Utilities/*.app.
			if entry.IsDir() {
				subEntries, subErr := os.ReadDir(fullPath)
				if subErr != nil {
					s.addWarningIfError(frag, lang, fullPath, subErr)
					continue
				}
				for _, sub := range subEntries {
					if ctx.Err() != nil {
						return
					}
					subPath := filepath.Join(fullPath, sub.Name())
					if strings.HasSuffix(sub.Name(), ".app") && isDirOrSymlinkToDir(subPath, sub) {
						s.inspectMacOSApp(ctx, lang, subPath, seen, frag)
					}
				}
			}
		}
	}
}

func (s *Scanner) inspectMacOSApp(ctx context.Context, lang, appPath string, seen map[string]struct{}, frag *model.ScanFragment) {
	cleanPath := filepath.Clean(appPath)
	if _, ok := seen[cleanPath]; ok {
		return
	}
	seen[cleanPath] = struct{}{}

	appName := strings.TrimSuffix(filepath.Base(cleanPath), ".app")
	plistPath := filepath.Join(cleanPath, "Contents", "Info.plist")

	var version string
	var bundleID string
	if data, err := os.ReadFile(plistPath); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.addWarningIfError(frag, lang, plistPath, err)
		}
	} else {
		dict, parseErr := parseInfoPlistDict(data)
		if parseErr != nil {
			frag.Warnings = append(frag.Warnings, model.ScanWarning{
				Scanner: scannerName,
				Path:    plistPath,
				Message: formatPlistParseWarning(lang, parseErr),
			})
		} else {
			version = dict["CFBundleShortVersionString"]
			if version == "" {
				version = dict["CFBundleVersion"]
			}
			bundleID = dict["CFBundleIdentifier"]
			if dict["CFBundleName"] != "" && appName == "" {
				appName = dict["CFBundleName"]
			}
		}
	}

	statDir := cleanPath
	if resolved, err := filepath.EvalSymlinks(cleanPath); err == nil && resolved != "" {
		statDir = resolved
	}
	sizeBytes, lastMod := dirStats(ctx, lang, statDir, maxAppStatEntries, frag)
	if info, err := os.Stat(plistPath); err == nil && info.ModTime().After(lastMod) {
		lastMod = info.ModTime()
	}

	stale := !lastMod.IsZero() && s.currentTime().Sub(lastMod) > staleAppThreshold
	risk := model.RiskInfo
	var notes []string
	if bundleID != "" {
		notes = append(notes, bundleID)
	}
	if stale {
		risk = model.RiskLow
		days := int(s.currentTime().Sub(lastMod).Hours() / 24)
		notes = append(notes, i18n.Pick(lang,
			fmt.Sprintf("超过 %d 天未更新（阈值 180 天）", days),
			fmt.Sprintf("untouched for %d days (>180d)", days)))
		verText := version
		if verText == "" && i18n.IsZh(lang) {
			verText = "未知"
		}
		frag.Findings = append(frag.Findings, model.Finding{
			ID:        stableID("finding:stale_app", cleanPath),
			Scanner:   scannerName,
			Category:  "software_sprawl",
			RiskLevel: model.RiskLow,
			Title: i18n.Pick(lang,
				fmt.Sprintf("长期未更新的 macOS 应用：%s", appName),
				fmt.Sprintf("Stale macOS application: %s", appName)),
			Description: i18n.Pick(lang,
				fmt.Sprintf("%s 已超过 %d 天未更新（阈值 180 天），长期滞留会扩大本地攻击面。", appName, days),
				fmt.Sprintf("%s has not been modified for %d days (threshold: 180 days), expanding local attack surface.", appName, days)),
			Path: cleanPath,
			Evidence: i18n.Pick(lang,
				fmt.Sprintf("最后修改时间：%s；版本：%s", lastMod.UTC().Format(time.RFC3339), verText),
				fmt.Sprintf("last_modified=%s, version=%s", lastMod.UTC().Format(time.RFC3339), version)),
			Remediation: i18n.Pick(lang,
				"确认该应用是否仍需使用；卸载闲置应用包以收敛本地攻击面。",
				"Verify if this application is still needed; uninstall unused bundles to reduce attack surface."),
		})
	}

	frag.SoftwareAssets = append(frag.SoftwareAssets, model.SoftwareAsset{
		ID:           stableID("sw:macos_app", appName, cleanPath),
		Ecosystem:    "macos_app",
		Name:         appName,
		Version:      version,
		Path:         cleanPath,
		SizeBytes:    sizeBytes,
		LastModified: lastMod,
		Stale:        stale,
		RiskLevel:    risk,
		Notes:        i18n.JoinReasons(lang, notes),
	})
}

func (s *Scanner) scanHomebrew(ctx context.Context, lang, rootDir string, frag *model.ScanFragment) {
	cellarRoots := []string{
		joinRoot(rootDir, "opt/homebrew/Cellar"),
		joinRoot(rootDir, "usr/local/Cellar"),
	}
	for _, root := range cellarRoots {
		s.scanBrewDir(ctx, lang, root, "homebrew_formula", frag)
	}

	caskRoots := []string{
		joinRoot(rootDir, "opt/homebrew/Caskroom"),
		joinRoot(rootDir, "usr/local/Caskroom"),
	}
	for _, root := range caskRoots {
		s.scanBrewDir(ctx, lang, root, "homebrew_cask", frag)
	}
}

func (s *Scanner) scanBrewDir(ctx context.Context, lang, baseDir, ecosystem string, frag *model.ScanFragment) {
	pkgs, err := os.ReadDir(baseDir)
	if err != nil {
		s.addWarningIfError(frag, lang, baseDir, err)
		return
	}
	for _, pkgEntry := range pkgs {
		if ctx.Err() != nil {
			return
		}
		pkgName := pkgEntry.Name()
		if strings.HasPrefix(pkgName, ".") || !pkgEntry.IsDir() {
			continue
		}
		pkgDir := filepath.Join(baseDir, pkgName)
		vers, err := os.ReadDir(pkgDir)
		if err != nil {
			s.addWarningIfError(frag, lang, pkgDir, err)
			continue
		}
		for _, verEntry := range vers {
			if ctx.Err() != nil {
				return
			}
			verName := verEntry.Name()
			if strings.HasPrefix(verName, ".") || !verEntry.IsDir() {
				continue
			}
			verDir := filepath.Join(pkgDir, verName)
			sizeBytes, lastMod := dirStats(ctx, lang, verDir, 0, frag)
			frag.SoftwareAssets = append(frag.SoftwareAssets, model.SoftwareAsset{
				ID:           stableID("sw:"+ecosystem, pkgName, verName, verDir),
				Ecosystem:    ecosystem,
				Name:         pkgName,
				Version:      verName,
				Path:         verDir,
				SizeBytes:    sizeBytes,
				LastModified: lastMod,
				RiskLevel:    model.RiskInfo,
			})
		}
	}
}

type packageJSON struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Scripts      map[string]string `json:"scripts"`
	Dependencies map[string]string `json:"dependencies"`
}

func (s *Scanner) scanNPMAndNPX(ctx context.Context, lang, homeDir, rootDir string, frag *model.ScanFragment) {
	npmRoots := []string{
		joinRoot(rootDir, "opt/homebrew/lib/node_modules"),
		joinRoot(rootDir, "usr/local/lib/node_modules"),
	}
	if homeDir != "" {
		npmRoots = append(npmRoots, filepath.Join(homeDir, ".npm-global", "lib", "node_modules"))
		// fnm node versions
		for _, fnmBase := range []string{
			filepath.Join(homeDir, ".local", "share", "fnm", "node-versions"),
			filepath.Join(homeDir, "Library", "Application Support", "fnm", "node-versions"),
		} {
			for _, verDir := range s.listSubdirs(lang, fnmBase, frag) {
				npmRoots = append(npmRoots, filepath.Join(verDir, "installation", "lib", "node_modules"))
			}
		}
		// nvm node versions
		nvmBase := filepath.Join(homeDir, ".nvm", "versions", "node")
		for _, verDir := range s.listSubdirs(lang, nvmBase, frag) {
			npmRoots = append(npmRoots, filepath.Join(verDir, "lib", "node_modules"))
		}
	}

	seenNM := make(map[string]struct{})
	for _, nmDir := range npmRoots {
		clean := filepath.Clean(nmDir)
		if _, ok := seenNM[clean]; ok {
			continue
		}
		seenNM[clean] = struct{}{}
		s.scanNodeModulesDir(ctx, lang, clean, "npm_global", "", frag)
	}

	// Shadow npx caches: <HomeDir>/.npm/_npx/*
	if homeDir != "" {
		npxRoot := filepath.Join(homeDir, ".npm", "_npx")
		entries, err := os.ReadDir(npxRoot)
		if err != nil {
			s.addWarningIfError(frag, lang, npxRoot, err)
			return
		}
		for _, entry := range entries {
			if ctx.Err() != nil {
				return
			}
			if strings.HasPrefix(entry.Name(), ".") || !entry.IsDir() {
				continue
			}
			hashName := entry.Name()
			hashDir := filepath.Join(npxRoot, hashName)

			nmCount := s.scanNodeModulesDir(ctx, lang, filepath.Join(hashDir, "node_modules"), "npx_cache", hashName, frag)

			// Also inspect <hashDir>/package.json directly.
			wrapperPkgPath := filepath.Join(hashDir, "package.json")
			if data, readErr := os.ReadFile(wrapperPkgPath); readErr == nil {
				var pkg packageJSON
				if jsonErr := json.Unmarshal(data, &pkg); jsonErr != nil {
					frag.Warnings = append(frag.Warnings, model.ScanWarning{
						Scanner: scannerName,
						Path:    wrapperPkgPath,
						Message: i18n.Pick(lang, "package.json 解析失败，JSON 格式无效", fmt.Sprintf("invalid package.json: %v", jsonErr)),
					})
				} else {
					hooks := detectInstallHooks(pkg.Scripts)
					// Record wrapper package.json if it has its own name, install hooks, or no node_modules entries were found.
					if pkg.Name != "" || len(hooks) > 0 || nmCount == 0 {
						name := pkg.Name
						if name == "" && len(pkg.Dependencies) > 0 {
							deps := make([]string, 0, len(pkg.Dependencies))
							for k := range pkg.Dependencies {
								deps = append(deps, k)
							}
							sort.Strings(deps)
							name = strings.Join(deps, ", ")
						}
						if name == "" {
							name = "npx-cache-" + hashName
						}
						wrapperNote := i18n.Pick(lang,
							"影子 npx 缓存包装器（"+hashName+"）",
							"shadow npx cache wrapper ("+hashName+")")
						s.recordNPMPackage(ctx, lang, "npx_cache", name, pkg.Version, hashDir, wrapperPkgPath, hooks, wrapperNote, frag)
					}
				}
			} else if !errors.Is(readErr, os.ErrNotExist) {
				s.addWarningIfError(frag, lang, wrapperPkgPath, readErr)
			}
		}
	}
}

func (s *Scanner) listSubdirs(lang, parent string, frag *model.ScanFragment) []string {
	entries, err := os.ReadDir(parent)
	if err != nil {
		s.addWarningIfError(frag, lang, parent, err)
		return nil
	}
	var out []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") || !entry.IsDir() {
			continue
		}
		out = append(out, filepath.Join(parent, entry.Name()))
	}
	return out
}

func (s *Scanner) scanNodeModulesDir(ctx context.Context, lang, nmDir, ecosystem, cacheTag string, frag *model.ScanFragment) int {
	entries, err := os.ReadDir(nmDir)
	if err != nil {
		s.addWarningIfError(frag, lang, nmDir, err)
		return 0
	}

	count := 0
	for _, entry := range entries {
		if ctx.Err() != nil {
			return count
		}
		name := entry.Name()
		if name == ".bin" || (!strings.HasPrefix(name, "@") && strings.HasPrefix(name, ".")) {
			continue
		}
		pkgPath := filepath.Join(nmDir, name)
		if !isDirOrSymlinkToDir(pkgPath, entry) {
			continue
		}
		if strings.HasPrefix(name, "@") {
			scopedEntries, subErr := os.ReadDir(pkgPath)
			if subErr != nil {
				s.addWarningIfError(frag, lang, pkgPath, subErr)
				continue
			}
			for _, sub := range scopedEntries {
				if strings.HasPrefix(sub.Name(), ".") {
					continue
				}
				subPath := filepath.Join(pkgPath, sub.Name())
				if !isDirOrSymlinkToDir(subPath, sub) {
					continue
				}
				if s.inspectNPMPackageDir(ctx, lang, ecosystem, name+"/"+sub.Name(), subPath, cacheTag, frag) {
					count++
				}
			}
			continue
		}
		if s.inspectNPMPackageDir(ctx, lang, ecosystem, name, pkgPath, cacheTag, frag) {
			count++
		}
	}
	return count
}

func isDirOrSymlinkToDir(path string, entry os.DirEntry) bool {
	if entry.IsDir() {
		return true
	}
	if entry.Type()&os.ModeSymlink != 0 {
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			return true
		}
	}
	return false
}

func (s *Scanner) inspectNPMPackageDir(ctx context.Context, lang, ecosystem, fallbackName, pkgDir, cacheTag string, frag *model.ScanFragment) bool {
	pkgJSONPath := filepath.Join(pkgDir, "package.json")
	data, err := os.ReadFile(pkgJSONPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.addWarningIfError(frag, lang, pkgJSONPath, err)
		}
		return false
	}

	var pkg packageJSON
	if err := json.Unmarshal(data, &pkg); err != nil {
		frag.Warnings = append(frag.Warnings, model.ScanWarning{
			Scanner: scannerName,
			Path:    pkgJSONPath,
			Message: i18n.Pick(lang, "package.json 解析失败，JSON 格式无效", fmt.Sprintf("invalid package.json: %v", err)),
		})
		return false
	}

	name := pkg.Name
	if name == "" {
		name = fallbackName
	}
	hooks := detectInstallHooks(pkg.Scripts)
	notes := ""
	if cacheTag != "" {
		notes = i18n.Pick(lang, "影子 npx 缓存（"+cacheTag+"）", "shadow npx cache ("+cacheTag+")")
	}
	s.recordNPMPackage(ctx, lang, ecosystem, name, pkg.Version, pkgDir, pkgJSONPath, hooks, notes, frag)
	return true
}

func detectInstallHooks(scripts map[string]string) map[string]string {
	if len(scripts) == 0 {
		return nil
	}
	hooks := make(map[string]string)
	for _, key := range []string{"preinstall", "install", "postinstall"} {
		if cmd := strings.TrimSpace(scripts[key]); cmd != "" {
			hooks[key] = cmd
		}
	}
	if len(hooks) == 0 {
		return nil
	}
	return hooks
}

func (s *Scanner) recordNPMPackage(ctx context.Context, lang, ecosystem, name, version, pkgDir, pkgJSONPath string, hooks map[string]string, baseNote string, frag *model.ScanFragment) {
	sizeBytes, lastMod := dirStats(ctx, lang, pkgDir, 0, frag)
	hasHook := len(hooks) > 0
	risk := model.RiskInfo
	if ecosystem == "npx_cache" {
		risk = model.RiskLow
	}

	var noteParts []string
	if baseNote != "" {
		noteParts = append(noteParts, baseNote)
	}

	if hasHook {
		risk = model.RiskMedium
		suspicious := false
		var hookParts []string
		for _, k := range []string{"preinstall", "install", "postinstall"} {
			cmd, ok := hooks[k]
			if !ok {
				continue
			}
			if isSuspiciousInstallScript(cmd) {
				suspicious = true
			}
			if len(cmd) > 120 {
				cmd = cmd[:117] + "..."
			}
			hookParts = append(hookParts, fmt.Sprintf("%s=%q", k, cmd))
		}
		if suspicious || ecosystem == "npx_cache" {
			risk = model.RiskHigh
		}
		noteParts = append(noteParts, i18n.Pick(lang,
			"安装生命周期脚本："+strings.Join(hookParts, "、"),
			"lifecycle hooks: "+strings.Join(hookParts, ", ")))

		titlePrefix := "npm global package"
		zhTitle := fmt.Sprintf("npm 全局包包含安装生命周期脚本：%s", name)
		zhEco := "npm 全局包"
		if ecosystem == "npx_cache" {
			titlePrefix = "Shadow npx cache package"
			zhTitle = fmt.Sprintf("影子 npx 缓存包包含安装生命周期脚本：%s", name)
			zhEco = "npx 缓存"
		}
		frag.Findings = append(frag.Findings, model.Finding{
			ID:        stableID("finding:npm_hook", ecosystem, name, pkgJSONPath),
			Scanner:   scannerName,
			Category:  "software_supply_chain",
			RiskLevel: risk,
			Title: i18n.Pick(lang,
				zhTitle,
				fmt.Sprintf("%s has install lifecycle script: %s", titlePrefix, name)),
			Description: i18n.Pick(lang,
				fmt.Sprintf("软件包 %s（%s）定义了会在安装过程中自动执行的 npm 生命周期脚本。", name, zhEco),
				fmt.Sprintf("Package %s (%s) defines npm lifecycle install script(s) that execute automatically during installation.", name, ecosystem)),
			Path:     pkgJSONPath,
			Evidence: i18n.JoinReasons(lang, hookParts),
			Remediation: i18n.Pick(lang,
				"审计安装生命周期脚本内容；清理不再使用的影子 npx 缓存（~/.npm/_npx），对不可信包安装时使用 --ignore-scripts 参数。",
				"Audit the lifecycle script contents; remove unused shadow npx caches (~/.npm/_npx) or install with --ignore-scripts when untrusted."),
		})
	}

	frag.SoftwareAssets = append(frag.SoftwareAssets, model.SoftwareAsset{
		ID:             stableID("sw:"+ecosystem, name, pkgDir),
		Ecosystem:      ecosystem,
		Name:           name,
		Version:        version,
		Path:           pkgDir,
		SizeBytes:      sizeBytes,
		LastModified:   lastMod,
		HasInstallHook: hasHook,
		RiskLevel:      risk,
		Notes:          i18n.JoinReasons(lang, noteParts),
	})
}

func isSuspiciousInstallScript(cmd string) bool {
	lower := strings.ToLower(cmd)
	for _, needle := range []string{
		"curl ", "curl\t", "wget ", "wget\t",
		"sh -c", "bash -c", "zsh -c",
		"| sh", "| bash", "|sh", "|bash",
		"eval ", "base64", "powershell",
		"node -e", "python -c", "python3 -c",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func (s *Scanner) scanPythonAndLocalBin(ctx context.Context, lang, homeDir string, frag *model.ScanFragment) {
	if homeDir == "" {
		return
	}

	// uv tools: <HomeDir>/.local/share/uv/tools/*
	uvToolsDir := filepath.Join(homeDir, ".local", "share", "uv", "tools")
	s.scanPythonToolDir(ctx, lang, uvToolsDir, "uv_tool", frag)

	// pipx venvs: <HomeDir>/.local/pipx/venvs/* and <HomeDir>/.pipx/venvs/*
	for _, pipxDir := range []string{
		filepath.Join(homeDir, ".local", "pipx", "venvs"),
		filepath.Join(homeDir, ".pipx", "venvs"),
	} {
		s.scanPythonToolDir(ctx, lang, pipxDir, "pipx", frag)
	}

	// uv cache size summary: <HomeDir>/.cache/uv
	uvCacheDir := filepath.Join(homeDir, ".cache", "uv")
	if info, err := os.Stat(uvCacheDir); err == nil && info.IsDir() {
		sizeBytes, lastMod := dirStats(ctx, lang, uvCacheDir, 0, frag)
		risk := model.RiskInfo
		threshold := s.uvCacheWarnBytes
		if threshold <= 0 {
			threshold = uvCacheWarnBytes
		}
		if sizeBytes > threshold {
			risk = model.RiskLow
			frag.Findings = append(frag.Findings, model.Finding{
				ID:        stableID("finding:uv_cache", uvCacheDir),
				Scanner:   scannerName,
				Category:  "software_sprawl",
				RiskLevel: model.RiskLow,
				Title:     i18n.Pick(lang, "uv 包缓存目录占用空间过大", "Large uv package cache directory"),
				Description: i18n.Pick(lang,
					fmt.Sprintf("位于 %s 的 uv 缓存目录当前占用 %.2f GiB 磁盘空间。", uvCacheDir, float64(sizeBytes)/(1<<30)),
					fmt.Sprintf("uv cache at %s occupies %.2f GiB.", uvCacheDir, float64(sizeBytes)/(1<<30))),
				Path: uvCacheDir,
				Evidence: i18n.Pick(lang,
					fmt.Sprintf("目录大小：%d 字节", sizeBytes),
					fmt.Sprintf("size_bytes=%d", sizeBytes)),
				Remediation: i18n.Pick(lang,
					"执行 `uv cache clean` 或 `uv cache prune` 清理缓存以释放磁盘空间。",
					"Run `uv cache clean` or `uv cache prune` to reclaim disk space."),
			})
		}
		frag.SoftwareAssets = append(frag.SoftwareAssets, model.SoftwareAsset{
			ID:           stableID("sw:uv_cache", uvCacheDir),
			Ecosystem:    "uv_tool",
			Name:         "uv-cache",
			Path:         uvCacheDir,
			SizeBytes:    sizeBytes,
			LastModified: lastMod,
			RiskLevel:    risk,
			Notes:        i18n.Pick(lang, "uv 缓存目录汇总", "uv cache directory summary"),
		})
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		s.addWarningIfError(frag, lang, uvCacheDir, err)
	}

	// Standalone executables in <HomeDir>/.local/bin
	localBinDir := filepath.Join(homeDir, ".local", "bin")
	s.scanLocalBin(ctx, lang, localBinDir, frag)
}

func (s *Scanner) scanPythonToolDir(ctx context.Context, lang, baseDir, ecosystem string, frag *model.ScanFragment) {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		s.addWarningIfError(frag, lang, baseDir, err)
		return
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !entry.IsDir() {
			continue
		}
		toolDir := filepath.Join(baseDir, name)
		sizeBytes, lastMod := dirStats(ctx, lang, toolDir, 0, frag)
		version := extractPythonToolVersion(toolDir, name, ecosystem)
		frag.SoftwareAssets = append(frag.SoftwareAssets, model.SoftwareAsset{
			ID:           stableID("sw:"+ecosystem, name, toolDir),
			Ecosystem:    ecosystem,
			Name:         name,
			Version:      version,
			Path:         toolDir,
			SizeBytes:    sizeBytes,
			LastModified: lastMod,
			RiskLevel:    model.RiskInfo,
		})
	}
}

var uvReceiptVerRe = regexp.MustCompile(`specifier\s*=\s*"==([^"]+)"`)

func extractPythonToolVersion(toolDir, name, ecosystem string) string {
	if ecosystem == "pipx" {
		metaPath := filepath.Join(toolDir, "pipx_metadata.json")
		if data, err := os.ReadFile(metaPath); err == nil {
			var meta struct {
				MainPackage struct {
					PackageVersion string `json:"package_version"`
				} `json:"main_package"`
			}
			if json.Unmarshal(data, &meta) == nil && meta.MainPackage.PackageVersion != "" {
				return meta.MainPackage.PackageVersion
			}
		}
	}
	if ecosystem == "uv_tool" {
		receiptPath := filepath.Join(toolDir, "uv-receipt.toml")
		if data, err := os.ReadFile(receiptPath); err == nil {
			if m := uvReceiptVerRe.FindSubmatch(data); len(m) == 2 {
				return string(m[1])
			}
		}
	}

	// Fallback: inspect lib/python*/site-packages/<normalized_name>-<ver>.dist-info
	libDir := filepath.Join(toolDir, "lib")
	pyEntries, err := os.ReadDir(libDir)
	if err != nil {
		return ""
	}
	norm := strings.ToLower(strings.ReplaceAll(name, "-", "_"))
	for _, py := range pyEntries {
		if !py.IsDir() || !strings.HasPrefix(py.Name(), "python") {
			continue
		}
		spDir := filepath.Join(libDir, py.Name(), "site-packages")
		spEntries, err := os.ReadDir(spDir)
		if err != nil {
			continue
		}
		for _, sp := range spEntries {
			if !sp.IsDir() || !strings.HasSuffix(sp.Name(), ".dist-info") {
				continue
			}
			base := strings.TrimSuffix(sp.Name(), ".dist-info")
			idx := strings.LastIndex(base, "-")
			if idx <= 0 {
				continue
			}
			pkg := strings.ToLower(strings.ReplaceAll(base[:idx], "-", "_"))
			if pkg == norm {
				return base[idx+1:]
			}
		}
	}
	return ""
}

func (s *Scanner) scanLocalBin(ctx context.Context, lang, localBinDir string, frag *model.ScanFragment) {
	entries, err := os.ReadDir(localBinDir)
	if err != nil {
		s.addWarningIfError(frag, lang, localBinDir, err)
		return
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		fullPath := filepath.Join(localBinDir, name)
		info, err := os.Lstat(fullPath)
		if err != nil {
			s.addWarningIfError(frag, lang, fullPath, err)
			continue
		}
		mode := info.Mode()
		if mode&os.ModeSymlink != 0 {
			target, _ := os.Readlink(fullPath)
			notes := i18n.Pick(lang, "托管符号链接", "managed symlink")
			if target != "" {
				notes = i18n.Pick(lang, "符号链接 -> "+target, "symlink -> "+target)
			}
			frag.SoftwareAssets = append(frag.SoftwareAssets, model.SoftwareAsset{
				ID:           stableID("sw:local_bin", name, fullPath),
				Ecosystem:    "local_bin",
				Name:         name,
				Path:         fullPath,
				SizeBytes:    info.Size(),
				LastModified: info.ModTime(),
				RiskLevel:    model.RiskInfo,
				Notes:        notes,
			})
			continue
		}

		if mode.IsRegular() {
			execBit := mode&0111 != 0
			risk := model.RiskLow
			title := i18n.Pick(lang,
				fmt.Sprintf("~/.local/bin 中存在独立文件（非符号链接）：%s", name),
				fmt.Sprintf("Standalone non-symlink file in ~/.local/bin: %s", name))
			notes := i18n.Pick(lang, "独立文件（非符号链接）", "standalone non-symlink file")
			if execBit {
				risk = model.RiskMedium
				title = i18n.Pick(lang,
					fmt.Sprintf("~/.local/bin 中存在独立可执行文件（非符号链接）：%s", name),
					fmt.Sprintf("Standalone non-symlink executable in ~/.local/bin: %s", name))
				notes = i18n.Pick(lang, "独立可执行文件（非符号链接）", "standalone non-symlink executable")
			}
			frag.SoftwareAssets = append(frag.SoftwareAssets, model.SoftwareAsset{
				ID:           stableID("sw:local_bin", name, fullPath),
				Ecosystem:    "local_bin",
				Name:         name,
				Path:         fullPath,
				SizeBytes:    info.Size(),
				LastModified: info.ModTime(),
				RiskLevel:    risk,
				Notes:        notes,
			})
			frag.Findings = append(frag.Findings, model.Finding{
				ID:        stableID("finding:local_bin_standalone", fullPath),
				Scanner:   scannerName,
				Category:  "shadow_binary",
				RiskLevel: risk,
				Title:     title,
				Description: i18n.Pick(lang,
					fmt.Sprintf("%s 是位于 %s 的独立文件（非包管理器创建的符号链接）；若 ~/.local/bin 位于用户 PATH 前列，该文件将被优先执行。", name, localBinDir),
					fmt.Sprintf("%s is a standalone file (not a package-manager symlink) in %s, which takes precedence on user PATH if ~/.local/bin is listed early.", name, localBinDir)),
				Path: fullPath,
				Evidence: i18n.Pick(lang,
					fmt.Sprintf("权限模式：%s；文件大小：%d 字节", mode.String(), info.Size()),
					fmt.Sprintf("mode=%s, size_bytes=%d", mode.String(), info.Size())),
				Remediation: i18n.Pick(lang,
					"核实该独立二进制文件或脚本的来源；如非必要，建议替换为 Homebrew、uv 或 pipx 管理的符号链接。",
					"Verify the provenance of this standalone binary/script or replace it with a package-managed symlink (Homebrew, uv, or pipx)."),
			})
		}
	}
}
