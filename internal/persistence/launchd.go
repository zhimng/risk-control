package persistence

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

type launchdTarget struct {
	dir      string
	category string
}

type plistData struct {
	Label            string
	Program          string
	ProgramArguments []string
	RunAtLoad        bool
}

func (s *Scanner) scanLaunchd(ctx context.Context, homeDir, rootDir, lang string, frag *model.ScanFragment) {
	var targets []launchdTarget
	if homeDir != "" {
		targets = append(targets, launchdTarget{
			dir:      filepath.Join(homeDir, "Library", "LaunchAgents"),
			category: "user_launch_agent",
		})
	}
	targets = append(targets,
		launchdTarget{
			dir:      filepath.Join(rootDir, "Library", "LaunchAgents"),
			category: "system_launch_agent",
		},
		launchdTarget{
			dir:      filepath.Join(rootDir, "Library", "LaunchDaemons"),
			category: "launch_daemon",
		},
	)

	for _, t := range targets {
		if ctx.Err() != nil {
			return
		}
		s.scanLaunchdDir(ctx, t.dir, t.category, rootDir, lang, frag)
	}
}

func (s *Scanner) scanLaunchdDir(ctx context.Context, dir, category, rootDir, lang string, frag *model.ScanFragment) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		if isPermissionError(err) {
			appendWarning(frag, dir, i18n.Pick(lang,
				fmt.Sprintf("读取 %s 时权限不足：%v", dir, err),
				fmt.Sprintf("permission denied reading %s: %v", dir, err),
			))
			return
		}
		appendWarning(frag, dir, i18n.Pick(lang,
			fmt.Sprintf("读取 %s 失败：%v", dir, err),
			fmt.Sprintf("failed to read %s: %v", dir, err),
		))
		return
	}

	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".plist") {
			continue
		}

		plistPath := filepath.Join(dir, entry.Name())
		raw, err := os.ReadFile(plistPath)
		if err != nil {
			if isPermissionError(err) {
				appendWarning(frag, plistPath, i18n.Pick(lang,
					fmt.Sprintf("读取 plist 时权限不足：%v", err),
					fmt.Sprintf("permission denied reading plist: %v", err),
				))
			} else {
				appendWarning(frag, plistPath, i18n.Pick(lang,
					fmt.Sprintf("读取 plist 失败：%v", err),
					fmt.Sprintf("failed to read plist: %v", err),
				))
			}
			continue
		}

		hash := bytesSHA256(raw)
		parsed, err := s.parsePlist(ctx, lang, plistPath, raw)
		if err != nil {
			appendWarning(frag, plistPath, i18n.Pick(lang,
				fmt.Sprintf("解析 plist 失败：%v", err),
				fmt.Sprintf("failed to parse plist: %v", err),
			))
			continue
		}

		name := parsed.Label
		if name == "" {
			name = strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		}

		execPath, fullCmd := resolvePlistCommand(parsed)

		var (
			binaryExists bool
			resolvedBin  string
			sig          signatureInfo
		)

		if execPath != "" {
			resolvedBin, binaryExists = resolveExecutable(execPath, rootDir)
			if binaryExists {
				sig = s.checkSignature(ctx, resolvedBin)
			}
		}

		risk, reasons := evaluateLaunchdRisk(lang, category, parsed, execPath, fullCmd, binaryExists, sig)
		reasonStr := i18n.JoinReasons(lang, reasons)
		itemID := stableID("pers-"+category, plistPath)

		item := model.PersistenceItem{
			ID:        itemID,
			Category:  category,
			Name:      name,
			Path:      plistPath,
			Command:   fullCmd,
			Hash:      hash,
			Signed:    sig.Signed,
			Signer:    sig.Signer,
			RunAtLoad: parsed.RunAtLoad,
			RiskLevel: risk,
			Reason:    reasonStr,
		}
		frag.PersistenceItems = append(frag.PersistenceItems, item)

		if risk != model.RiskInfo {
			catLabel := launchdCategoryLabel(lang, category)
			frag.Findings = append(frag.Findings, model.Finding{
				ID:          stableID("find-launchd", plistPath),
				Scanner:     scannerName,
				Category:    category,
				RiskLevel:   risk,
				Title:       i18n.Pick(lang, fmt.Sprintf("可疑的%s：%s", catLabel, name), fmt.Sprintf("Suspicious %s: %s", catLabel, name)),
				Description: reasonStr,
				Path:        plistPath,
				Evidence:    fullCmd,
				Remediation: i18n.Pick(lang,
					fmt.Sprintf("请检查 %s，如未经授权请使用 `launchctl bootout` 卸载并移除。", plistPath),
					fmt.Sprintf("Inspect %s and unload/remove it with `launchctl bootout` if unauthorized.", plistPath),
				),
			})
		}
	}
}

func launchdCategoryLabel(lang, cat string) string {
	switch cat {
	case "user_launch_agent":
		return i18n.Pick(lang, "用户级 LaunchAgent", "User LaunchAgent")
	case "system_launch_agent":
		return i18n.Pick(lang, "系统级 LaunchAgent", "System LaunchAgent")
	case "launch_daemon":
		return "LaunchDaemon"
	default:
		return i18n.Pick(lang, "Launchd 启动项", "Launchd item")
	}
}

func resolvePlistCommand(p plistData) (execPath string, fullCmd string) {
	if p.Program != "" && len(p.ProgramArguments) == 0 {
		return p.Program, p.Program
	}
	if len(p.ProgramArguments) > 0 {
		execPath = p.Program
		if execPath == "" {
			execPath = p.ProgramArguments[0]
		}
		if p.Program != "" && p.Program != p.ProgramArguments[0] {
			return execPath, p.Program + " " + strings.Join(p.ProgramArguments, " ")
		}
		return execPath, strings.Join(p.ProgramArguments, " ")
	}
	return "", ""
}

func resolveExecutable(execPath, rootDir string) (string, bool) {
	if execPath == "" {
		return "", false
	}
	if info, err := os.Stat(execPath); err == nil && !info.IsDir() {
		return execPath, true
	}
	if rootDir != "" && rootDir != "/" && strings.HasPrefix(execPath, "/") && !strings.HasPrefix(execPath, rootDir+string(filepath.Separator)) {
		alt := filepath.Join(rootDir, execPath)
		if info, err := os.Stat(alt); err == nil && !info.IsDir() {
			return alt, true
		}
	}
	return execPath, false
}

func evaluateLaunchdRisk(
	lang string,
	category string,
	parsed plistData,
	execPath string,
	fullCmd string,
	binaryExists bool,
	sig signatureInfo,
) (model.RiskLevel, []string) {
	risk := model.RiskInfo
	var reasons []string
	hasSuspiciousPath := false

	if susp, reason := pathSuspicionLang(lang, execPath); susp {
		risk = maxRisk(risk, model.RiskHigh)
		reasons = append(reasons, reason)
		hasSuspiciousPath = true
	}

	// Check arguments for suspicious script paths (e.g., /bin/sh /tmp/payload.sh)
	for _, arg := range parsed.ProgramArguments[minInt(1, len(parsed.ProgramArguments)):] {
		if strings.HasPrefix(arg, "/") {
			if susp, reason := pathSuspicionLang(lang, arg); susp {
				risk = maxRisk(risk, model.RiskHigh)
				reasons = append(reasons, i18n.Pick(lang, "命令参数"+reason, "argument "+reason))
				hasSuspiciousPath = true
				break
			}
		}
	}

	// Check inline shell payload patterns
	if hasSuspiciousCommandPayload(fullCmd) {
		risk = maxRisk(risk, model.RiskCritical)
		reasons = append(reasons, i18n.Pick(lang, "命令中包含可疑的内联脚本或远程下载载荷", "suspicious inline script/download payload in command"))
	}

	if execPath != "" && !binaryExists {
		risk = maxRisk(risk, model.RiskMedium)
		reasons = append(reasons, i18n.Pick(lang,
			fmt.Sprintf("目标可执行文件缺失：%s", execPath),
			fmt.Sprintf("target binary missing: %s", execPath),
		))
	} else if parsed.RunAtLoad && sig.Checked && !sig.Signed {
		if category == "launch_daemon" || category == "system_launch_agent" {
			risk = maxRisk(risk, model.RiskHigh)
		} else {
			risk = maxRisk(risk, model.RiskMedium)
		}
		if sig.Signer == "adhoc" {
			reasons = append(reasons, i18n.Pick(lang, "RunAtLoad 可执行文件仅使用临时签名", "RunAtLoad binary is adhoc-signed"))
		} else {
			reasons = append(reasons, i18n.Pick(lang, "RunAtLoad 可执行文件未签名", "RunAtLoad binary is unsigned"))
		}
	}

	// Escalate to critical if RunAtLoad + unsigned + suspicious path
	if parsed.RunAtLoad && (!sig.Signed || !binaryExists) && risk == model.RiskHigh && hasSuspiciousPath {
		risk = model.RiskCritical
	}

	return risk, reasons
}

func hasSuspiciousCommandPayload(cmd string) bool {
	if cmd == "" {
		return false
	}
	if reCurlPipeShell.MatchString(cmd) || reBase64Eval.MatchString(cmd) {
		return true
	}
	lower := strings.ToLower(cmd)
	if (strings.Contains(lower, "curl ") || strings.Contains(lower, "wget ")) &&
		(strings.Contains(lower, "| sh") || strings.Contains(lower, "|sh") ||
			strings.Contains(lower, "| bash") || strings.Contains(lower, "|bash") ||
			strings.Contains(lower, "| zsh") || strings.Contains(lower, "|zsh")) {
		return true
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (s *Scanner) parsePlist(ctx context.Context, lang, path string, raw []byte) (plistData, error) {
	if !bytes.HasPrefix(raw, []byte("bplist")) {
		if parsed, err := parseXMLPlist(lang, raw); err == nil {
			return parsed, nil
		}
	}

	// Fallback to plutil for binary plists or non-XML text plists on macOS
	res := s.runCmd(ctx, "plutil", "-convert", "json", "-o", "-", path)
	if res.Err != nil {
		stderrStr := strings.TrimSpace(string(res.Stderr))
		if i18n.IsZh(lang) {
			return plistData{}, fmt.Errorf("plutil 转换失败：%w（%s）", res.Err, stderrStr)
		}
		return plistData{}, fmt.Errorf("plutil conversion failed: %w (%s)", res.Err, stderrStr)
	}

	var m map[string]any
	if err := json.Unmarshal(res.Stdout, &m); err != nil {
		if i18n.IsZh(lang) {
			return plistData{}, fmt.Errorf("plutil 返回了无效的 JSON：%w", err)
		}
		return plistData{}, fmt.Errorf("invalid plutil json: %w", err)
	}
	return extractPlistMap(m), nil
}

func parseXMLPlist(lang string, raw []byte) (plistData, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			return plistData{}, err
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "plist" {
			val, err := decodePlistChildren(dec, "plist")
			if err != nil {
				return plistData{}, err
			}
			m, ok := val.(map[string]any)
			if !ok {
				return plistData{}, errors.New(i18n.Pick(lang, "plist 根节点不是字典类型", "plist root is not a dict"))
			}
			return extractPlistMap(m), nil
		}
	}
}

func decodePlistChildren(dec *xml.Decoder, endTag string) (any, error) {
	var result any
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			val, err := decodePlistValue(dec, t.Name.Local)
			if err != nil {
				return nil, err
			}
			result = val
		case xml.EndElement:
			if t.Name.Local == endTag {
				return result, nil
			}
		}
	}
}

func decodePlistValue(dec *xml.Decoder, tag string) (any, error) {
	switch tag {
	case "dict":
		m := make(map[string]any)
		var curKey string
		haveKey := false
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if t.Name.Local == "key" {
					var k string
					if err := dec.DecodeElement(&k, &t); err != nil {
						return nil, err
					}
					curKey = k
					haveKey = true
				} else {
					val, err := decodePlistValue(dec, t.Name.Local)
					if err != nil {
						return nil, err
					}
					if haveKey {
						m[curKey] = val
						haveKey = false
					}
				}
			case xml.EndElement:
				if t.Name.Local == "dict" {
					return m, nil
				}
			}
		}
	case "array":
		var arr []any
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				val, err := decodePlistValue(dec, t.Name.Local)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			case xml.EndElement:
				if t.Name.Local == "array" {
					return arr, nil
				}
			}
		}
	case "string", "date", "data", "integer", "real":
		var s string
		if err := readSimpleElementText(dec, tag, &s); err != nil {
			return nil, err
		}
		return s, nil
	case "true":
		if err := skipToEnd(dec, tag); err != nil {
			return nil, err
		}
		return true, nil
	case "false":
		if err := skipToEnd(dec, tag); err != nil {
			return nil, err
		}
		return false, nil
	default:
		if err := skipToEnd(dec, tag); err != nil {
			return nil, err
		}
		return nil, nil
	}
}

func readSimpleElementText(dec *xml.Decoder, tag string, out *string) error {
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			if t.Name.Local == tag {
				*out = strings.TrimSpace(b.String())
				return nil
			}
		}
	}
}

func skipToEnd(dec *xml.Decoder, tag string) error {
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil && err != io.EOF {
			return err
		}
		if err == io.EOF {
			return nil
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
		case xml.EndElement:
			if t.Name.Local == tag && depth == 1 {
				return nil
			}
			depth--
		}
	}
	return nil
}

func extractPlistMap(m map[string]any) plistData {
	var out plistData
	if v, ok := m["Label"].(string); ok {
		out.Label = v
	}
	if v, ok := m["Program"].(string); ok {
		out.Program = v
	}
	if v, ok := m["RunAtLoad"].(bool); ok {
		out.RunAtLoad = v
	}
	if rawArgs, ok := m["ProgramArguments"].([]any); ok {
		for _, item := range rawArgs {
			if s, ok := item.(string); ok {
				out.ProgramArguments = append(out.ProgramArguments, s)
			}
		}
	}
	return out
}
