package persistence

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

var reCronEnvLine = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\s*=`)

func (s *Scanner) scanCron(ctx context.Context, rootDir string, isLive bool, frag *model.ScanFragment) {
	s.scanCronWithLang(ctx, rootDir, isLive, i18n.LangEN, frag)
}

func (s *Scanner) scanCronWithLang(ctx context.Context, rootDir string, isLive bool, lang string, frag *model.ScanFragment) {
	if isLive {
		res := s.runCmd(ctx, "crontab", "-l")
		if res.Err != nil {
			stderrLower := strings.ToLower(string(res.Stderr))
			if strings.Contains(stderrLower, "no crontab for") {
				// Normal empty user crontab; nothing to report.
			} else if isCmdPermissionDenied(res) {
				appendWarning(frag, "crontab -l", i18n.Pick(lang,
					fmt.Sprintf("执行 crontab -l 时权限不足：%s", strings.TrimSpace(string(res.Stderr))),
					fmt.Sprintf("permission denied running crontab -l: %s", strings.TrimSpace(string(res.Stderr))),
				))
			} else if len(res.Stdout) == 0 && strings.TrimSpace(string(res.Stderr)) != "" {
				appendWarning(frag, "crontab -l", i18n.Pick(lang,
					fmt.Sprintf("执行 crontab -l 失败：%s", strings.TrimSpace(string(res.Stderr))),
					fmt.Sprintf("crontab -l failed: %s", strings.TrimSpace(string(res.Stderr))),
				))
			}
		}
		if len(res.Stdout) > 0 {
			s.parseCronContent(lang, string(res.Stdout), "crontab -l", false, frag)
		}
	}

	etcCrontab := filepath.Join(rootDir, "etc", "crontab")
	raw, err := os.ReadFile(etcCrontab)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		if isPermissionError(err) {
			appendWarning(frag, etcCrontab, i18n.Pick(lang,
				fmt.Sprintf("读取 %s 时权限不足：%v", etcCrontab, err),
				fmt.Sprintf("permission denied reading %s: %v", etcCrontab, err),
			))
			return
		}
		appendWarning(frag, etcCrontab, i18n.Pick(lang,
			fmt.Sprintf("读取 %s 失败：%v", etcCrontab, err),
			fmt.Sprintf("failed to read %s: %v", etcCrontab, err),
		))
		return
	}
	s.parseCronContent(lang, string(raw), etcCrontab, true, frag)
}

func (s *Scanner) parseCronContent(lang, content, sourcePath string, hasUserField bool, frag *model.ScanFragment) {
	fileHash := bytesSHA256([]byte(content))
	lines := strings.Split(content, "\n")

	for idx, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || reCronEnvLine.MatchString(line) {
			continue
		}

		schedule, cmd := extractCronScheduleAndCmd(line, hasUserField)
		if cmd == "" {
			continue
		}

		runAtLoad := strings.EqualFold(schedule, "@reboot")
		risk, reasons := evaluateCronRisk(lang, cmd, runAtLoad)
		reasonStr := i18n.JoinReasons(lang, reasons)
		if reasonStr == "" && runAtLoad {
			reasonStr = i18n.Pick(lang, "@reboot 开机自启 Cron 任务", "@reboot scheduled cron entry")
		}

		name := fmt.Sprintf("cron:%s#%d", filepath.Base(sourcePath), idx+1)
		if sourcePath == "crontab -l" {
			name = fmt.Sprintf("user-crontab#%d", idx+1)
		}

		itemKey := fmt.Sprintf("%s:%d:%s", sourcePath, idx+1, line)
		item := model.PersistenceItem{
			ID:        stableID("pers-cron", itemKey),
			Category:  "cron",
			Name:      name,
			Path:      sourcePath,
			Command:   line,
			Hash:      fileHash,
			RunAtLoad: runAtLoad,
			RiskLevel: risk,
			Reason:    reasonStr,
		}
		frag.PersistenceItems = append(frag.PersistenceItems, item)

		if risk != model.RiskInfo {
			frag.Findings = append(frag.Findings, model.Finding{
				ID:          stableID("find-cron", itemKey),
				Scanner:     scannerName,
				Category:    "cron",
				RiskLevel:   risk,
				Title:       i18n.Pick(lang, fmt.Sprintf("%s 中存在可疑的 Cron 任务", sourcePath), fmt.Sprintf("Suspicious cron job in %s", sourcePath)),
				Description: reasonStr,
				Path:        sourcePath,
				Evidence: i18n.Pick(lang,
					fmt.Sprintf("第 %d 行：%s", idx+1, line),
					fmt.Sprintf("line %d: %s", idx+1, line),
				),
				Remediation: i18n.Pick(lang,
					fmt.Sprintf("请审查 %s 第 %d 行的 Cron 条目，如未经授权请予以移除。", sourcePath, idx+1),
					fmt.Sprintf("Review cron entry at line %d in %s and remove if unauthorized.", idx+1, sourcePath),
				),
			})
		}
	}
}

func extractCronScheduleAndCmd(line string, hasUserField bool) (schedule, cmd string) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", ""
	}
	if strings.HasPrefix(fields[0], "@") {
		cmdIdx := 1
		if hasUserField && len(fields) >= 3 {
			cmdIdx = 2
		}
		if cmdIdx >= len(fields) {
			return fields[0], ""
		}
		return fields[0], strings.Join(fields[cmdIdx:], " ")
	}
	minFields := 6
	if hasUserField {
		minFields = 7
	}
	if len(fields) < minFields {
		return "", line
	}
	return strings.Join(fields[:5], " "), strings.Join(fields[minFields-1:], " ")
}

func evaluateCronRisk(lang, cmd string, runAtLoad bool) (model.RiskLevel, []string) {
	risk := model.RiskInfo
	var reasons []string

	if hasSuspiciousCommandPayload(cmd) {
		risk = maxRisk(risk, model.RiskCritical)
		reasons = append(reasons, i18n.Pick(lang, "Cron 任务中包含远程下载或编码载荷执行", "remote download or encoded payload execution in cron"))
	}

	// Check command tokens for suspicious paths
	for _, tok := range strings.Fields(cmd) {
		cleanTok := strings.Trim(tok, `"'();&|`)
		if strings.HasPrefix(cleanTok, "/") {
			if susp, r := pathSuspicionLang(lang, cleanTok); susp {
				risk = maxRisk(risk, model.RiskHigh)
				reasons = append(reasons, r)
				break
			}
		}
	}

	lower := strings.ToLower(cmd)
	if strings.Contains(lower, "/dev/tcp/") || strings.Contains(lower, "nc -e") || strings.Contains(lower, "ncat -e") {
		risk = maxRisk(risk, model.RiskCritical)
		reasons = append(reasons, i18n.Pick(lang, "Cron 任务中存在疑似反弹 Shell 命令", "potential reverse shell command in cron"))
	}

	if runAtLoad {
		risk = maxRisk(risk, model.RiskLow)
		if len(reasons) == 0 {
			reasons = append(reasons, i18n.Pick(lang, "在 @reboot 时自动执行", "executes automatically on @reboot"))
		}
	}

	return risk, reasons
}
